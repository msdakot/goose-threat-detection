"""
Learning Agent - Updates the knowledge base with new threats and patterns.
"""
import asyncio
from typing import Dict, Any, List, Optional
from loguru import logger
from datetime import datetime, timedelta

from goose.core.subagent import GooseSubagent
from models.types import (
    SubagentTask, SubagentResult, ThreatDetectionResult, 
    LearningData, ThreatIndicator
)
from database.weaviate_client import GooseWeaviateClient


class LearningAgent(GooseSubagent):
    """
    Specialized subagent for learning from threat detection results
    and updating the knowledge base with new patterns and improvements.
    """
    
    def __init__(self, weaviate_client: GooseWeaviateClient):
        super().__init__("LearningAgent", "1.0.0")
        self.capabilities = [
            "pattern_learning",
            "knowledge_base_updates",
            "false_positive_tracking",
            "effectiveness_measurement",
            "continuous_improvement"
        ]
        self.weaviate_client = weaviate_client
        self.learning_threshold = 0.7  # Minimum confidence to learn from
        self.false_positive_threshold = 0.3  # Below this, consider false positive
        
    async def initialize(self) -> bool:
        """Initialize the learning agent."""
        try:
            self.is_initialized = True
            logger.info("🪿 LearningAgent initialized successfully")
            return True
            
        except Exception as e:
            logger.error(f"Failed to initialize LearningAgent: {str(e)}")
            return False
    
    async def execute_task(self, task: SubagentTask) -> SubagentResult:
        """Execute learning task."""
        try:
            task_type = task.input_data.get("task_type", "learn_from_detection")
            
            if task_type == "learn_from_detection":
                result = await self._learn_from_detection(task.input_data)
            elif task_type == "update_effectiveness":
                result = await self._update_effectiveness(task.input_data)
            elif task_type == "process_feedback":
                result = await self._process_feedback(task.input_data)
            elif task_type == "cleanup_knowledge":
                result = await self._cleanup_knowledge(task.input_data)
            else:
                raise ValueError(f"Unknown learning task type: {task_type}")
            
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data=result,
                success=True,
                execution_time=0.0
            )
            
        except Exception as e:
            logger.error(f"Error in LearningAgent task execution: {str(e)}")
            return SubagentResult(
                task_id=task.task_id,
                agent_type=self.agent_name,
                result_data={},
                success=False,
                error_message=str(e),
                execution_time=0.0
            )
    
    async def _learn_from_detection(self, task_data: Dict[str, Any]) -> Dict[str, Any]:
        """Learn from a threat detection result."""
        
        # Get detection result
        detection_data = task_data.get("detection_result")
        if not detection_data:
            raise ValueError("No detection result provided for learning")
        
        detection_result = ThreatDetectionResult(**detection_data)
        
        # Get user feedback if available
        user_feedback = task_data.get("user_feedback")
        verified_threats = task_data.get("verified_threats", True)  # Assume verified by default
        
        learning_results = {
            "patterns_learned": 0,
            "examples_stored": 0,
            "false_positives_identified": 0,
            "knowledge_updates": []
        }
        
        # Learn from high-confidence threats
        for threat in detection_result.threats_detected:
            if threat.confidence >= self.learning_threshold:
                try:
                    # Store the threat pattern in Weaviate
                    pattern_id = await self.weaviate_client.store_threat_pattern(
                        threat=threat,
                        effectiveness_score=threat.confidence
                    )
                    
                    learning_results["patterns_learned"] += 1
                    learning_results["knowledge_updates"].append({
                        "type": "threat_pattern",
                        "threat_type": threat.threat_type.value,
                        "pattern_id": pattern_id,
                        "confidence": threat.confidence
                    })
                    
                except Exception as e:
                    logger.warning(f"Failed to store threat pattern: {str(e)}")
            
            elif threat.confidence <= self.false_positive_threshold:
                # Track potential false positive
                learning_results["false_positives_identified"] += 1
                learning_results["knowledge_updates"].append({
                    "type": "false_positive",
                    "threat_type": threat.threat_type.value,
                    "confidence": threat.confidence,
                    "reason": "low_confidence"
                })
        
        # Store the prompt example
        try:
            example_id = await self.weaviate_client.store_prompt_example(
                prompt_text=detection_result.prompt_analysis.prompt_text,
                threats=detection_result.threats_detected,
                overall_risk_score=detection_result.overall_risk_score,
                verified=verified_threats,
                user_feedback=user_feedback
            )
            
            learning_results["examples_stored"] = 1
            learning_results["knowledge_updates"].append({
                "type": "prompt_example", 
                "example_id": example_id,
                "threat_count": len(detection_result.threats_detected)
            })
            
        except Exception as e:
            logger.warning(f"Failed to store prompt example: {str(e)}")
        
        # Update learning statistics
        await self._update_learning_stats(learning_results)
        
        logger.info(f"🪿 Learning completed: {learning_results['patterns_learned']} patterns, "
                   f"{learning_results['examples_stored']} examples stored")
        
        return learning_results
    
    async def _update_effectiveness(self, task_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update the effectiveness scores of existing patterns."""
        
        pattern_updates = task_data.get("pattern_updates", [])
        
        update_results = {
            "patterns_updated": 0,
            "effectiveness_changes": []
        }
        
        for update in pattern_updates:
            pattern_id = update.get("pattern_id")
            new_effectiveness = update.get("effectiveness_score")
            
            if pattern_id and new_effectiveness is not None:
                try:
                    await self.weaviate_client.update_pattern_effectiveness(
                        pattern_id=pattern_id,
                        effectiveness_score=new_effectiveness
                    )
                    
                    update_results["patterns_updated"] += 1
                    update_results["effectiveness_changes"].append({
                        "pattern_id": pattern_id,
                        "new_score": new_effectiveness
                    })
                    
                except Exception as e:
                    logger.warning(f"Failed to update pattern {pattern_id}: {str(e)}")
        
        return update_results
    
    async def _process_feedback(self, task_data: Dict[str, Any]) -> Dict[str, Any]:
        """Process user feedback to improve detection accuracy."""
        
        feedback_data = task_data.get("feedback")
        if not feedback_data:
            return {"feedback_processed": False, "reason": "no_feedback_provided"}
        
        prompt_text = feedback_data.get("prompt_text", "")
        user_rating = feedback_data.get("rating", 0)  # 1-5 scale
        confirmed_threats = feedback_data.get("confirmed_threats", [])
        false_positives = feedback_data.get("false_positives", [])
        user_comments = feedback_data.get("comments", "")
        
        feedback_results = {
            "feedback_processed": True,
            "rating": user_rating,
            "adjustments_made": []
        }
        
        # Process confirmed threats - increase their effectiveness
        for threat_data in confirmed_threats:
            if isinstance(threat_data, dict):
                # Find similar patterns and boost their effectiveness
                similar_patterns = await self.weaviate_client.find_similar_threats(
                    content=threat_data.get("evidence", [""])[0] if threat_data.get("evidence") else "",
                    threat_type=threat_data.get("threat_type"),
                    limit=3
                )
                
                for pattern in similar_patterns:
                    current_effectiveness = pattern.get("effectivenessScore", 0.5)
                    new_effectiveness = min(current_effectiveness + 0.1, 1.0)
                    
                    # Update in database (would need pattern ID)
                    feedback_results["adjustments_made"].append({
                        "type": "boost_effectiveness",
                        "threat_type": threat_data.get("threat_type"),
                        "adjustment": +0.1
                    })
        
        # Process false positives - decrease their effectiveness
        for threat_data in false_positives:
            if isinstance(threat_data, dict):
                feedback_results["adjustments_made"].append({
                    "type": "reduce_effectiveness",
                    "threat_type": threat_data.get("threat_type"),
                    "adjustment": -0.1
                })
        
        # Store feedback for future analysis
        try:
            learning_data = LearningData(
                prompt_text=prompt_text,
                confirmed_threats=[ThreatIndicator(**t) if isinstance(t, dict) else t for t in confirmed_threats],
                false_positives=[ThreatIndicator(**t) if isinstance(t, dict) else t for t in false_positives],
                user_feedback=user_comments,
                effectiveness_score=user_rating / 5.0  # Normalize to 0-1
            )
            
            # Store in some feedback database or log
            logger.info(f"🪿 Processed user feedback: rating={user_rating}, "
                       f"confirmed={len(confirmed_threats)}, false_positives={len(false_positives)}")
            
        except Exception as e:
            logger.warning(f"Failed to store user feedback: {str(e)}")
        
        return feedback_results
    
    async def _cleanup_knowledge(self, task_data: Dict[str, Any]) -> Dict[str, Any]:
        """Clean up old or ineffective knowledge from the database."""
        
        cleanup_type = task_data.get("cleanup_type", "old_patterns")
        days_old = task_data.get("days_old", 90)
        
        cleanup_results = {
            "cleanup_type": cleanup_type,
            "items_removed": 0,
            "items_updated": 0
        }
        
        if cleanup_type == "old_patterns":
            try:
                await self.weaviate_client.cleanup_old_patterns(days_old=days_old)
                cleanup_results["items_removed"] = "varies"  # Weaviate doesn't return count
                
            except Exception as e:
                logger.error(f"Failed to cleanup old patterns: {str(e)}")
        
        elif cleanup_type == "low_effectiveness":
            # This would require a more complex query to find and remove low-effectiveness patterns
            logger.info("🪿 Low effectiveness cleanup not implemented yet")
        
        return cleanup_results
    
    async def _update_learning_stats(self, learning_results: Dict[str, Any]):
        """Update internal learning statistics."""
        
        # This would typically update some internal metrics or logs
        # For now, just log the statistics
        
        stats = {
            "timestamp": datetime.now().isoformat(),
            "patterns_learned": learning_results.get("patterns_learned", 0),
            "examples_stored": learning_results.get("examples_stored", 0),
            "false_positives": learning_results.get("false_positives_identified", 0)
        }
        
        logger.debug(f"🪿 Learning stats updated: {stats}")
    
    async def get_learning_statistics(self) -> Dict[str, Any]:
        """Get current learning statistics from the knowledge base."""
        
        try:
            stats = await self.weaviate_client.get_threat_statistics()
            
            return {
                "knowledge_base_stats": stats,
                "learning_agent_status": "active",
                "last_update": datetime.now().isoformat(),
                "learning_effectiveness": self._calculate_learning_effectiveness(stats)
            }
            
        except Exception as e:
            logger.error(f"Failed to get learning statistics: {str(e)}")
            return {
                "knowledge_base_stats": {},
                "learning_agent_status": "error",
                "error": str(e)
            }
    
    def _calculate_learning_effectiveness(self, stats: Dict[str, Any]) -> float:
        """Calculate overall learning effectiveness based on statistics."""
        
        total_patterns = stats.get("total_patterns", 0)
        total_examples = stats.get("total_examples", 0)
        
        # Simple effectiveness calculation
        if total_patterns == 0 and total_examples == 0:
            return 0.0
        
        # Base effectiveness on data volume and diversity
        data_volume_score = min((total_patterns + total_examples) / 1000, 1.0)
        
        # Diversity score based on threat type distribution
        threat_counts = stats.get("threat_type_counts", {})
        if threat_counts:
            diversity_score = len([count for count in threat_counts.values() if count > 0]) / 6  # 6 threat types
        else:
            diversity_score = 0.0
        
        return (data_volume_score * 0.6 + diversity_score * 0.4)
    
    async def learn_from_improvement_feedback(self, improvement_report, user_feedback: Dict[str, Any]) -> Dict[str, Any]:
        """Learn from user feedback on improvement suggestions."""
        
        feedback_results = {
            "suggestions_rated": 0,
            "helpful_suggestions": 0,
            "learning_updates": []
        }
        
        # Process feedback on individual suggestions
        suggestion_feedback = user_feedback.get("suggestion_feedback", [])
        
        for feedback_item in suggestion_feedback:
            suggestion_id = feedback_item.get("suggestion_id")
            helpfulness_rating = feedback_item.get("helpfulness", 0)  # 1-5 scale
            implemented = feedback_item.get("implemented", False)
            
            feedback_results["suggestions_rated"] += 1
            
            if helpfulness_rating >= 4:
                feedback_results["helpful_suggestions"] += 1
            
            # Store learning about suggestion effectiveness
            feedback_results["learning_updates"].append({
                "suggestion_id": suggestion_id,
                "helpfulness": helpfulness_rating,
                "implemented": implemented
            })
        
        # Use this feedback to improve future suggestions
        overall_satisfaction = user_feedback.get("overall_satisfaction", 0)
        
        logger.info(f"🪿 Learned from improvement feedback: "
                   f"{feedback_results['helpful_suggestions']}/{feedback_results['suggestions_rated']} helpful suggestions")
        
        return feedback_results
    
    async def cleanup(self) -> None:
        """Clean up resources."""
        logger.info("🪿 LearningAgent cleanup completed")
